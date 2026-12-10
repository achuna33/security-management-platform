/**
 * 执行过程——Agent 执行管线的画布式流程图（类 Dify/n8n 节点编排，蛇形布局）。
 * 主干 3 列 S 型推进、工具挂附件列、补齐处置走右侧回环；
 * 画布按容器宽度自动缩放，一屏看全流程无需滚动。
 * horizontal=true 时退回紧凑横条（表格展开行等窄容器用）。
 * 面向用户的文案与图标：步骤名走中文映射，图标用 antd 图标（不用 emoji）。
 */
import React from 'react';
import { Space, Tooltip, Typography } from 'antd';
import {
  BarChartOutlined,
  CheckCircleFilled,
  ClockCircleOutlined,
  CloseCircleFilled,
  LoadingOutlined,
  MessageOutlined,
  MinusCircleOutlined,
  ToolOutlined,
} from '@ant-design/icons';
import type { ExecutionStep } from '../utils/executionSteps';
import { formatStepMs, stepColor } from '../utils/executionSteps';
import { executionStepIcon } from '../utils/executionStepIcon';
import { humanizeTechnicalText } from '../utils/humanizeTechnicalText';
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
              <div style={{ fontWeight: 600, marginBottom: 4 }}>
                {executionStepIcon(step.icon ?? step.key)} {step.label}
              </div>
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
              <Text style={{ fontSize: 14 }}>{executionStepIcon(step.icon ?? step.key)}</Text>
              <StatusIcon status={step.status} />
            </div>
            <Text
              strong={isActive}
              style={{
                fontSize: 11,
                // 没有中文映射的步骤名（内部名原样）降为次要颜色
                color: isActive
                  ? '#1677ff'
                  : step.status === 'error'
                    ? '#ff4d4f'
                    : step.unmappedLabel
                      ? '#8c8c8c'
                      : undefined,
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
                {/* 后端步骤明细是内部词原文（INV-1 / pass x/8 等），过一遍替换表 */}
                {humanizeTechnicalText(step.detail)}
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
        padding: '6px 12px',
        background: '#fafafa',
        borderRadius: 6,
        marginBottom: 8,
        fontSize: 12,
      }}
    >
      <Space size={12} wrap>
        {stats.llmCalls != null && (
          <Text type="secondary"><MessageOutlined /> {stats.llmCalls} 轮</Text>
        )}
        {stats.toolCalls != null && stats.toolCalls > 0 && (
          <Text type="secondary"><ToolOutlined /> {stats.toolCalls} 次工具调用</Text>
        )}
        {(stats.tokensIn != null || stats.tokensOut != null) && (stats.tokensIn ?? 0) + (stats.tokensOut ?? 0) > 0 && (
          <Text type="secondary">
            <BarChartOutlined /> 输入 {(stats.tokensIn ?? 0).toLocaleString()} / 输出 {(stats.tokensOut ?? 0).toLocaleString()} token
          </Text>
        )}
        {stats.durationMs != null && stats.durationMs > 0 && (
          <Tooltip title="各执行事件记录的耗时之和（事件级 duration_ms 累计），不是批次整体墙钟耗时">
            <Text type="secondary"><ClockCircleOutlined /> 事件耗时合计 {formatStepMs(stats.durationMs)}</Text>
          </Tooltip>
        )}
      </Space>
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

  return (
    <div>
      {statsBar}
      <FlowCanvas nodes={nodes} edges={edges} />
    </div>
  );
};

export default ExecutionBlackboard;
