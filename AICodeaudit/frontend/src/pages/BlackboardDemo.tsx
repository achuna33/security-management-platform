/**
 * 执行黑板演示页——无需后端，用模拟数据展示画布流程图的动态效果。
 * 路由 /demo/blackboard（无鉴权，开发验证用）。
 * 剧情含完整拓扑：工具节点挂模型推理右侧、链契约漏链→修复→回炉重审回环边。
 */
import React, { useEffect, useState } from 'react';
import { Button, Card, Space, Typography } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import ExecutionBlackboard from '../components/ExecutionBlackboard';
import type { ExecutionStep } from '../utils/executionSteps';
import { PHASE_META } from '../utils/executionSteps';
import { toolNameLabel } from '../utils/toolNameLabels';

const { Title, Text } = Typography;

/** 初始脊柱（含 repair 占位，画布一开始就铺出完整流程） */
const BASE_ORDER = [
  'prepare', 'workflow_sync', 'llm', 'chain_contract', 'repair', 'edge_intake', 'saving', 'plan_gate', 'publish', 'complete',
];

function baseSteps(): ExecutionStep[] {
  return BASE_ORDER.map((key) => ({
    key,
    label: PHASE_META[key]?.label ?? key,
    icon: PHASE_META[key]?.icon ?? 'step',
    status: 'pending' as const,
    description: PHASE_META[key]?.description,
  }));
}

/** 把所有 active 置 done，再激活目标 */
function advance(steps: ExecutionStep[], key: string, detail?: string): ExecutionStep[] {
  return steps.map((s) => {
    if (s.key === key) return { ...s, status: 'active', detail: detail ?? s.detail ?? null };
    if (s.status === 'active') return { ...s, status: 'done', durationMs: s.durationMs ?? 1400 };
    return s;
  });
}

function setStatus(steps: ExecutionStep[], key: string, patch: Partial<ExecutionStep>): ExecutionStep[] {
  return steps.map((s) => (s.key === key ? { ...s, ...patch } : s));
}

function insertTool(steps: ExecutionStep[], toolName: string, durationMs: number): ExecutionStep[] {
  const next = [...steps];
  const at = next.findIndex((s) => s.key === 'chain_contract');
  const display = toolNameLabel(toolName);
  next.splice(at, 0, {
    key: `tool:${toolName}`,
    label: display.label,
    unmappedLabel: !display.mapped,
    icon: 'tool',
    status: 'done',
    durationMs,
    detail: 'tool_call',
    description: `Agent 调用工具 ${display.label}，结果实时返回模型`,
  });
  return next;
}

/** 剧情脚本：每帧一次纯状态变换（steps 副本进、副本出） */
type Frame = (s: ExecutionStep[]) => ExecutionStep[];

const SCRIPT: Frame[] = [
  (s) => advance(s, 'prepare', '组装漏洞上下文'),
  (s) => advance(s, 'workflow_sync', 'runtime ok'),
  (s) => advance(s, 'llm', '轮次 1/2'),
  (s) => insertTool(s, 'supplement_methods', 1200),
  (s) => insertTool(s, 'expand_frontier', 80),
  (s) => insertTool(s, 'run_sast_rules', 450),
  (s) => setStatus(advance(s, 'chain_contract', '校验 3 条链'), 'llm', { status: 'done', detail: '1 轮完成', durationMs: 8200 }),
  (s) => setStatus(s, 'chain_contract', { status: 'done', detail: '漏链 1 条', durationMs: 300 }),
  (s) => setStatus(advance(s, 'repair', '追问补链'), 'repair', { detail: '漏链 1 条待补齐' }),
  // 回环：修复后 llm 重新激活重审
  (s) => setStatus(advance(s, 'llm', '轮次 2/2'), 'repair', { status: 'done', durationMs: 900 }),
  (s) => advance(s, 'chain_contract', '复审 3 条链'),
  (s) => setStatus(advance(s, 'edge_intake', '1 条边待验'), 'chain_contract', { status: 'done', detail: '通过 3/3', durationMs: 260 }),
  (s) => setStatus(advance(s, 'saving', '写入 3 链'), 'edge_intake', { status: 'done', detail: '1 边已验入图', durationMs: 410 }),
  (s) => setStatus(advance(s, 'plan_gate', '必检项核对'), 'saving', { status: 'done', durationMs: 620 }),
  (s) => setStatus(advance(s, 'publish', '同步'), 'plan_gate', { status: 'done', durationMs: 90 }),
  (s) => setStatus(advance(s, 'complete'), 'publish', { status: 'done', durationMs: 150 }),
  (s) => setStatus(s, 'complete', { status: 'done', durationMs: 60, detail: '审计完成' }),
];

/** 帧号 → 统计增量 */
function statDelta(frame: number): { llmCalls: number; toolCalls: number; tokensIn: number; tokensOut: number; durationMs: number } {
  if (frame >= 3 && frame <= 5) {
    return { llmCalls: 0, toolCalls: 1, tokensIn: 1500, tokensOut: 400, durationMs: 600 };
  }
  if (frame === 2 || frame === 9) {
    return { llmCalls: 1, toolCalls: 0, tokensIn: 3000, tokensOut: 800, durationMs: 4000 };
  }
  return { llmCalls: 0, toolCalls: 0, tokensIn: 0, tokensOut: 0, durationMs: 900 };
}

const FRAME_MS = 1300;

export default function BlackboardDemo() {
  const [steps, setSteps] = useState<ExecutionStep[]>(baseSteps);
  const [frame, setFrame] = useState(0);
  const [playing, setPlaying] = useState(true);
  const [round, setRound] = useState(0);
  const [stats, setStats] = useState({ llmCalls: 0, toolCalls: 0, tokensIn: 0, tokensOut: 0, durationMs: 0 });

  // 帧推进（帧号驱动，状态变换保持纯函数）
  useEffect(() => {
    if (frame === 0 || frame >= SCRIPT.length) return;
    setSteps((s) => SCRIPT[frame](s));
    const d = statDelta(frame);
    setStats((st) => ({
      llmCalls: st.llmCalls + d.llmCalls,
      toolCalls: st.toolCalls + d.toolCalls,
      tokensIn: st.tokensIn + d.tokensIn,
      tokensOut: st.tokensOut + d.tokensOut,
      durationMs: st.durationMs + d.durationMs,
    }));
  }, [frame]);

  // 定时器
  useEffect(() => {
    if (!playing) return;
    const timer = setInterval(() => {
      setFrame((prev) => {
        if (prev + 1 >= SCRIPT.length) {
          setPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, FRAME_MS);
    return () => clearInterval(timer);
  }, [playing, round]);

  const replay = () => {
    setSteps(baseSteps());
    setStats({ llmCalls: 0, toolCalls: 0, tokensIn: 0, tokensOut: 0, durationMs: 0 });
    setFrame(0);
    setRound((r) => r + 1);
    setPlaying(true);
  };

  return (
    <div style={{ padding: 24, maxWidth: 1060, margin: '0 auto' }}>
      <Title level={4}>执行过程（画布流程图）</Title>
      <Text type="secondary" style={{ display: 'block', marginBottom: 12 }}>
        模拟 PI Agent 审计全流程——主干蛇形推进一屏尽收，工具节点挂模型推理右侧，
        调用链漏链触发「补齐处置 → 回炉重审」回环边；活跃节点脉冲 + 连线流动。
      </Text>
      <Space style={{ marginBottom: 12 }}>
        <Button onClick={replay} icon={<ReloadOutlined />}>重播</Button>
        <Button onClick={() => setPlaying(!playing)}>{playing ? '暂停' : '继续'}</Button>
        <Text type="secondary" style={{ fontSize: 12 }}>
          帧 {Math.min(frame + 1, SCRIPT.length)}/{SCRIPT.length}
        </Text>
      </Space>
      <Card size="small">
        <ExecutionBlackboard steps={steps} stats={stats} />
      </Card>
    </div>
  );
}
