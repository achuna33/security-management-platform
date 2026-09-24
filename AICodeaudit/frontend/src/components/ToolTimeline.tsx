/**
 * S4/TODO-072：工具调用时间线——渲染 AgentGraphRunner/AgentToolbox 的工具执行事件。
 * 每条：图标 + 工具中文名 + 入参摘要（悬浮） + 时长 + 成败色 + 越界红标。
 * 数据源与 S7 台账 GraphListener 同构（onToolStarted/onToolCompleted）。
 */
import React from 'react';
import { Empty, Spin, Tag, Tooltip, Typography } from 'antd';
import { ClockCircleOutlined, CloseCircleOutlined, LockOutlined } from '@ant-design/icons';
import type { ToolEvent } from '../utils/toolTimeline';
import { formatMs, toolIcon, toolLabel, toolStatusColor } from '../utils/toolTimeline';

const { Text } = Typography;

export interface ToolTimelineProps {
  events: ToolEvent[];
  loading?: boolean;
  /** 最大显示条数（超出折叠计数） */
  maxVisible?: number;
}

const ToolTimeline: React.FC<ToolTimelineProps> = ({ events, loading, maxVisible = 20 }) => {
  if (loading) {
    return (
      <div style={{ padding: '12px 0', textAlign: 'center' }}>
        <Spin size="small" />
      </div>
    );
  }
  if (!events || events.length === 0) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无工具调用" />;
  }

  const visible = events.slice(0, maxVisible);
  const overflow = events.length - visible.length;
  const successCount = events.filter((e) => e.status === 'success').length;
  const errorCount = events.filter((e) => e.status === 'error').length;
  const deniedCount = events.filter((e) => e.scopeDenied).length;

  return (
    <div>
      {/* 汇总 */}
      <div style={{ display: 'flex', gap: 6, marginBottom: 8, flexWrap: 'wrap' }}>
        <Tag color="blue">{events.length} 次调用</Tag>
        {successCount > 0 && <Tag color="success">{successCount} 成功</Tag>}
        {errorCount > 0 && <Tag color="error">{errorCount} 失败</Tag>}
        {deniedCount > 0 && (
          <Tag color="red" icon={<LockOutlined />}>
            {deniedCount} 越界拒绝
          </Tag>
        )}
      </div>

      {/* 时间线 */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        {visible.map((event, index) => (
          <div
            key={`${event.toolName}-${index}`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              padding: '4px 8px',
              borderRadius: 6,
              background: event.scopeDenied ? '#fff2f0' : event.status === 'error' ? '#fffbe6' : '#fafafa',
              borderLeft: `3px solid ${
                event.scopeDenied ? '#ff4d4f' : event.status === 'success' ? '#52c41a' : event.status === 'error' ? '#faad14' : '#1677ff'
              }`,
            }}
          >
            {/* 图标 */}
            <Text style={{ fontSize: 14 }}>{toolIcon(event.toolName)}</Text>

            {/* 工具名 */}
            <Text strong style={{ fontSize: 12, minWidth: 72 }}>
              {toolLabel(event.toolName)}
            </Text>

            {/* 入参摘要 */}
            {event.argsSummary && (
              <Tooltip title={event.argsSummary}>
                <Text code style={{ fontSize: 10, maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {event.argsSummary}
                </Text>
              </Tooltip>
            )}

            {/* 越界 */}
            {event.scopeDenied && (
              <Tag color="red" style={{ margin: 0, fontSize: 10 }}>
                <LockOutlined /> SCOPE_DENIED
              </Tag>
            )}

            {/* 时长/状态 */}
            <span style={{ marginLeft: 'auto', display: 'flex', gap: 4, alignItems: 'center' }}>
              {event.status === 'running' ? (
                <ClockCircleOutlined spin style={{ color: '#1677ff', fontSize: 12 }} />
              ) : event.status === 'error' ? (
                <CloseCircleOutlined style={{ color: '#faad14', fontSize: 12 }} />
              ) : null}
              <Text type="secondary" style={{ fontSize: 11 }}>
                {formatMs(event.durationMs)}
              </Text>
            </span>
          </div>
        ))}
      </div>

      {/* 折叠计数 */}
      {overflow > 0 && (
        <Text type="secondary" style={{ fontSize: 11, marginTop: 4, display: 'block', textAlign: 'center' }}>
          还有 {overflow} 条更早的调用…
        </Text>
      )}
    </div>
  );
};

export default ToolTimeline;
