/**
 * 执行过程黑板——Agent 执行管线的画布式流程图（类 Dify/n8n 节点编排）。
 * 默认渲染点阵网格画布：卡片节点（状态色顶条 + 分类标签）+ 贝塞尔虚线连线，
 * 主干垂直推进、工具挂模型右侧、契约修复走回环边；活跃节点脉冲 + 出边流动虚线。
 * horizontal=true 时退回紧凑横条（表格展开行等窄容器用）。
 */
import React from 'react';
import { Tooltip, Typography } from 'antd';
import { CheckCircleFilled, CloseCircleFilled, LoadingOutlined, MinusCircleOutlined } from '@ant-design/icons';
import type { ExecutionStep } from '../utils/executionSteps';
import { formatStepMs, stepColor } from '../utils/executionSteps';
import FlowCanvas, { pipelineToFlow } from './FlowBlackboard';

const { Text } = Typography;

export interface ExecutionBlackboardProps {
  steps: ExecutionStep[];
  /** 紧凑模式（横向流水线，默认画布流程图） */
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

/** 紧凑横条（表格展开行等窄容器） */
const CompactStrip: React.FC<{
  steps: ExecutionStep[];
  onStepClick?: (step: ExecutionStep) => void;
}> = ({ steps, onStepClick }) => (
  <div style={{ display: 'flex', alignItems: 'flex-start', gap: 0, overflowX: 'auto', padding: '8px 0' }}>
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
                <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.85)', lineHeight: 1.5 }}>{step.description}</div>
              )}
              {step.durationMs != null && step.durationMs > 0 && (
                <div style={{ fontSize: 11, marginTop: 4, color: 'rgba(255,255,255,0.6)' }}>耗时 {formatStepMs(step.durationMs)}</div>
              )}
            </div>
          }
          placement="top"
        >
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              gap: 4,
              cursor: onStepClick ? 'pointer' : 'default',
              padding: '0 8px',
              borderRadius: 6,
              background: isActive ? '#e6f4ff' : step.status === 'error' ? '#fff2f0' : 'transparent',
              borderTop: `3px solid ${stepColor(step.status)}`,
              minWidth: 80,
              transition: 'background 0.3s',
            }}
            onClick={() => onStepClick?.(step)}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Text style={{ fontSize: 14 }}>{step.icon}</Text>
              <StatusIcon status={step.status} />
            </div>
            <Text
              strong={isActive}
              style={{
                fontSize: 11,
                color: isActive ? '#1677ff' : step.status === 'error' ? '#ff4d4f' : undefined,
                whiteSpace: 'nowrap',
              }}
            >
              {step.label}
            </Text>
            {step.durationMs != null && step.durationMs > 0 && (
              <Text type="secondary" style={{ fontSize: 10 }}>{formatStepMs(step.durationMs)}</Text>
            )}
            {step.detail && !isActive && (
              <Text type="secondary" style={{ fontSize: 10, maxWidth: 120, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {step.detail}
              </Text>
            )}
          </div>
          {!isLast && (
            <div
              style={{
                width: 20,
                height: 2,
                background: step.status === 'done' ? '#52c41a' : '#d9d9d9',
                margin: '4px 4px 0',
                alignSelf: 'center',
                borderRadius: 1,
              }}
            />
          )}
        </Tooltip>
      );
    })}
  </div>
);

const ExecutionBlackboard: React.FC<ExecutionBlackboardProps> = ({
  steps,
  horizontal,
  stats,
  onStepClick,
}) => {
  if (!steps || steps.length === 0) return null;

  const statsBar = stats && (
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
      {stats.llmCalls != null && <Text type="secondary">🧠 {stats.llmCalls} 轮</Text>}
      {stats.toolCalls != null && stats.toolCalls > 0 && <Text type="secondary">🔧 {stats.toolCalls} 次工具</Text>}
      {(stats.tokensIn != null || stats.tokensOut != null) && (stats.tokensIn ?? 0) + (stats.tokensOut ?? 0) > 0 && (
        <Text type="secondary">
          📊 {(stats.tokensIn ?? 0).toLocaleString()} in / {(stats.tokensOut ?? 0).toLocaleString()} out
        </Text>
      )}
      {stats.durationMs != null && stats.durationMs > 0 && (
        <Text type="secondary">⏱ {formatStepMs(stats.durationMs)}</Text>
      )}
    </div>
  );

  if (horizontal) {
    return (
      <div>
        {statsBar}
        <CompactStrip steps={steps} onStepClick={onStepClick} />
      </div>
    );
  }

  const { nodes, edges } = pipelineToFlow(steps);
  const containerRef = React.useRef<HTMLDivElement>(null);
  const activeKey = steps.find((s) => s.status === 'active')?.key ?? '';

  // 活跃节点自动滚动到可视区（黑板"镜头跟随"效果）
  React.useEffect(() => {
    if (!activeKey || !containerRef.current) return;
    const el = containerRef.current.querySelector(`[data-flow-active="true"]`);
    if (el) {
      el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
  }, [activeKey]);

  return (
    <div>
      {statsBar}
      <div ref={containerRef} style={{ maxHeight: 620, overflowY: 'auto', borderRadius: 10 }}>
        <FlowCanvas nodes={nodes} edges={edges} />
      </div>
    </div>
  );
};

export default ExecutionBlackboard;
