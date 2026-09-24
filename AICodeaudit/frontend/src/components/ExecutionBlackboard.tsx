/**
 * 执行过程黑板——Agent 执行管线的可视化步骤条。
 * 每个步骤：图标 + 名称 + 状态色 + 时延 + 补充信息。
 * 当前步骤带脉冲动画，失败步骤红色，跳过步骤黄色。
 * 支持工具步骤动态插入（applyToolEvent）与实时 token/轮次计数。
 */
import React from 'react';
import { Tooltip, Typography } from 'antd';
import { CheckCircleFilled, CloseCircleFilled, LoadingOutlined, MinusCircleOutlined } from '@ant-design/icons';
import type { ExecutionStep } from '../utils/executionSteps';
import { formatStepMs, phaseDescription, stepColor } from '../utils/executionSteps';

const { Text } = Typography;

export interface ExecutionBlackboardProps {
  steps: ExecutionStep[];
  /** 紧凑模式（横向流水线，默认竖向） */
  horizontal?: boolean;
  /** 实时统计（token/轮次/工具调用次数） */
  stats?: {
    tokensIn?: number;
    tokensOut?: number;
    llmCalls?: number;
    toolCalls?: number;
    durationMs?: number;
  };
  /** 步骤变化回调（用于外层联动） */
  onStepClick?: (step: ExecutionStep) => void;
}

const StatusIcon: React.FC<{ status: ExecutionStep['status'] }> = ({ status }) => {
  switch (status) {
    case 'done':
      return <CheckCircleFilled style={{ color: '#52c41a', fontSize: 14 }} />;
    case 'active':
      return <LoadingOutlined spin style={{ color: '#1677ff', fontSize: 14 }} />;
    case 'error':
      return <CloseCircleFilled style={{ color: '#ff4d4f', fontSize: 14 }} />;
    case 'skipped':
      return <MinusCircleOutlined style={{ color: '#faad14', fontSize: 14 }} />;
    default:
      return <span style={{ color: '#d9d9d9', fontSize: 14 }}>○</span>;
  }
};

const ExecutionBlackboard: React.FC<ExecutionBlackboardProps> = ({
  steps,
  horizontal,
  stats,
  onStepClick,
}) => {
  if (!steps || steps.length === 0) return null;

  const containerStyle: React.CSSProperties = horizontal
    ? { display: 'flex', alignItems: 'flex-start', gap: 0, overflowX: 'auto', padding: '8px 0' }
    : { display: 'flex', flexDirection: 'column', gap: 0 };

  return (
    <div>
      {/* 统计栏 */}
      {stats && (
        <div
          style={{
            display: 'flex',
            gap: 12,
            padding: '6px 12px',
            background: '#fafafa',
            borderRadius: 6,
            marginBottom: 8,
            fontSize: 12,
            flexWrap: 'wrap',
          }}
        >
          {stats.llmCalls != null && (
            <Text type="secondary">🧠 {stats.llmCalls} 轮</Text>
          )}
          {stats.toolCalls != null && stats.toolCalls > 0 && (
            <Text type="secondary">🔧 {stats.toolCalls} 次工具</Text>
          )}
          {(stats.tokensIn != null || stats.tokensOut != null) && (stats.tokensIn ?? 0) + (stats.tokensOut ?? 0) > 0 && (
            <Text type="secondary">
              📊 {(stats.tokensIn ?? 0).toLocaleString()} in / {(stats.tokensOut ?? 0).toLocaleString()} out
            </Text>
          )}
          {stats.durationMs != null && stats.durationMs > 0 && (
            <Text type="secondary">⏱ {formatStepMs(stats.durationMs)}</Text>
          )}
        </div>
      )}

      {/* 步骤条 */}
      <div style={containerStyle}>
        {steps.map((step, index) => {
          const isLast = index === steps.length - 1;
          const isActive = step.status === 'active';

          return (
            <Tooltip
                key={step.key}
                title={
                  <div style={{ maxWidth: 280 }}>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{step.icon} {step.label}</div>
                    {step.description && (
                      <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.85)', lineHeight: 1.5 }}>
                        {step.description}
                      </div>
                    )}
                    {step.durationMs != null && step.durationMs > 0 && (
                      <div style={{ fontSize: 11, marginTop: 4, color: 'rgba(255,255,255,0.6)' }}>
                        耗时 {formatStepMs(step.durationMs)}
                      </div>
                    )}
                  </div>
                }
                placement={horizontal ? 'top' : 'left'}
              >
              <div
                style={{
                  display: 'flex',
                  flexDirection: horizontal ? 'column' : 'row',
                  alignItems: horizontal ? 'center' : 'flex-start',
                  gap: horizontal ? 4 : 8,
                  cursor: onStepClick ? 'pointer' : 'default',
                  padding: horizontal ? '0 8px' : '6px 8px',
                  borderRadius: 6,
                  background: isActive ? '#e6f4ff' : step.status === 'error' ? '#fff2f0' : 'transparent',
                  borderLeft: horizontal ? 'none' : `3px solid ${stepColor(step.status)}`,
                  borderTop: horizontal ? `3px solid ${stepColor(step.status)}` : 'none',
                  minWidth: horizontal ? 80 : undefined,
                  transition: 'background 0.3s',
                  animation: isActive ? 'pulse 2s infinite' : undefined,
                }}
                onClick={() => onStepClick?.(step)}
              >
                {/* 序号+图标 */}
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  {!horizontal && (
                    <Text type="secondary" style={{ fontSize: 10, width: 18 }}>
                      {index + 1}.
                    </Text>
                  )}
                  <Text style={{ fontSize: 14 }}>{step.icon}</Text>
                  <StatusIcon status={step.status} />
                </div>

                {/* 步骤名 */}
                <Text
                  strong={isActive}
                  style={{
                    fontSize: 11,
                    color: isActive ? '#1677ff' : step.status === 'error' ? '#ff4d4f' : undefined,
                    whiteSpace: horizontal ? 'nowrap' : 'normal',
                  }}
                >
                  {step.label}
                </Text>

                {/* 时延 */}
                {step.durationMs != null && step.durationMs > 0 && (
                  <Text type="secondary" style={{ fontSize: 10 }}>
                    {formatStepMs(step.durationMs)}
                  </Text>
                )}

                {/* 补充信息 */}
                {step.detail && !isActive && (
                  <Text type="secondary" style={{ fontSize: 10, maxWidth: 120, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {step.detail}
                  </Text>
                )}
              </div>

              {/* 连接线 */}
              {!isLast && (
                <div
                  style={{
                    [horizontal ? 'width' : 'height']: 20,
                    [horizontal ? 'height' : 'width']: 2,
                    background: step.status === 'done' ? '#52c41a' : '#d9d9d9',
                    [horizontal ? 'marginLeft' : 'marginTop']: horizontal ? 4 : 2,
                    [horizontal ? 'marginRight' : 'marginBottom']: horizontal ? 4 : 2,
                    alignSelf: 'center',
                    borderRadius: 1,
                  } as React.CSSProperties}
                />
              )}
            </Tooltip>
          );
        })}
      </div>

      {/* CSS 动画 */}
      <style>{`
        @keyframes pulse {
          0% { box-shadow: 0 0 0 0 rgba(22, 119, 255, 0.2); }
          70% { box-shadow: 0 0 0 8px rgba(22, 119, 255, 0); }
          100% { box-shadow: 0 0 0 0 rgba(22, 119, 255, 0); }
        }
      `}</style>
    </div>
  );
};

export default ExecutionBlackboard;
