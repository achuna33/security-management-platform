/**
 * 执行黑板演示页——无需后端，用模拟数据展示动态效果。
 * 路由 /demo/blackboard（无鉴权，开发验证用）。
 */
import React, { useEffect, useState } from 'react';
import { Card, Switch, Typography } from 'antd';
import ExecutionBlackboard from '../components/ExecutionBlackboard';
import { buildPipeline, applyToolEvent, PHASE_META, type ExecutionStep } from '../utils/executionSteps';

const { Title, Text } = Typography;

// 模拟审计过程的步骤序列
const PHASE_SEQUENCE = [
  'prepare', 'workflow_sync', 'llm', 'llm', 'llm',
  'chain_contract', 'edge_intake', 'saving', 'plan_gate', 'publish', 'complete',
];

const TOOL_EVENTS = [
  { toolName: 'supplement_methods', durationMs: 1200 },
  { toolName: 'expand_frontier', durationMs: 80 },
  { toolName: 'run_sast_rules', durationMs: 450 },
];

export default function BlackboardDemo() {
  const [steps, setSteps] = useState<ExecutionStep[]>(buildPipeline(null));
  const [phaseIndex, setPhaseIndex] = useState(0);
  const [playing, setPlaying] = useState(true);
  const [toolIndex, setToolIndex] = useState(0);
  const [stats, setStats] = useState({ llmCalls: 0, toolCalls: 0, tokensIn: 0, tokensOut: 0, durationMs: 0 });

  useEffect(() => {
    if (!playing) return;
    const timer = setInterval(() => {
      setPhaseIndex((prev) => {
        const next = prev + 1;
        if (next >= PHASE_SEQUENCE.length) {
          setPlaying(false);
          return prev;
        }
        const phase = PHASE_SEQUENCE[next];
        setSteps(buildPipeline(phase));
        // 在 llm 阶段注入工具事件
        if (phase === 'llm' && toolIndex < TOOL_EVENTS.length) {
          const tool = TOOL_EVENTS[toolIndex];
          setSteps((s) => applyToolEvent(s, {
            type: 'tool_executed', toolName: tool.toolName, durationMs: tool.durationMs, success: true, turn: 1,
          }));
          setToolIndex((ti) => ti + 1);
          setStats((st) => ({
            ...st,
            toolCalls: st.toolCalls + 1,
            tokensIn: st.tokensIn + 1500,
            tokensOut: st.tokensOut + 400,
            durationMs: st.durationMs + tool.durationMs,
          }));
        }
        if (phase === 'llm') {
          setStats((st) => ({ ...st, llmCalls: st.llmCalls + 1 }));
        }
        return next;
      });
    }, 1200);
    return () => clearInterval(timer);
  }, [playing, toolIndex]);

  return (
    <div style={{ padding: 24, maxWidth: 600, margin: '0 auto' }}>
      <Title level={4}>📋 执行过程黑板演示</Title>
      <Text type="secondary" style={{ display: 'block', marginBottom: 16 }}>
        模拟 PI Agent 审计全流程——观察步骤推进、工具插入、动画效果。
        当前阶段: <Text code>{PHASE_SEQUENCE[Math.min(phaseIndex, PHASE_SEQUENCE.length - 1)]}</Text>
      </Text>
      <div style={{ marginBottom: 12 }}>
        <Switch checked={playing} onChange={setPlaying} checkedChildren="▶ 播放" unCheckedChildren="⏸ 暂停" />
      </div>
      <Card size="small">
        <ExecutionBlackboard steps={steps} stats={stats} />
      </Card>
    </div>
  );
}
