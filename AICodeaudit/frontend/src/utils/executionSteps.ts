/**
 * S6+/TODO-074 增强：执行步骤类型与组装——Agent 执行管线的步骤化模型。
 * 与后端 GraphListener/审计阶段上报同构：每个步骤有 status/label/detail/duration。
 */

export type StepStatus = 'pending' | 'active' | 'done' | 'error' | 'skipped';

export interface ExecutionStep {
  key: string;
  label: string;
  status: StepStatus;
  /** 时延 ms（done 后填入） */
  durationMs?: number | null;
  /** 补充信息（token 数/工具名/错误码等） */
  detail?: string | null;
  /** 图标 emoji */
  icon?: string;
}

export const PHASE_META: Record<string, { label: string; icon: string }> = {
  prepare: { label: '上下文组装', icon: '📦' },
  workflow_sync: { label: 'Agent 就绪检查', icon: '🔌' },
  llm: { label: '模型推理', icon: '🧠' },
  supplement: { label: '补码', icon: '📄' },
  tool_call: { label: '工具执行', icon: '🔧' },
  chain_contract: { label: '链契约校验', icon: '🔗' },
  edge_intake: { label: '边提议守门', icon: '🛡️' },
  repair: { label: '契约修复', icon: '🔄' },
  saving: { label: '结果落库', icon: '💾' },
  plan_gate: { label: 'INV-1 守门', icon: '🚪' },
  publish: { label: '双写发布', icon: '📡' },
  complete: { label: '完成', icon: '✅' },
};

export function phaseLabel(key: string): string {
  return PHASE_META[key]?.label ?? key;
}

export function phaseIcon(key: string): string {
  return PHASE_META[key]?.icon ?? '⚙️';
}

export function stepColor(status: StepStatus): string {
  switch (status) {
    case 'active': return '#1677ff';
    case 'done': return '#52c41a';
    case 'error': return '#ff4d4f';
    case 'skipped': return '#faad14';
    default: return '#d9d9d9';
  }
}

export function formatStepMs(ms?: number | null): string {
  if (ms == null) return '';
  if (ms < 100) return `${ms}ms`;
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

/** 从后端审计阶段标识（HitDefectAuditProgressReporter）构建标准步骤序列 */
export function buildPipeline(auditPhase?: string | null): ExecutionStep[] {
  const steps: ExecutionStep[] = [];
  const phaseOrder = ['prepare', 'workflow_sync', 'llm', 'chain_contract', 'edge_intake', 'saving', 'plan_gate', 'publish', 'complete'];
  const currentIndex = auditPhase ? phaseOrder.indexOf(auditPhase) : -1;

  for (let i = 0; i < phaseOrder.length; i++) {
    const key = phaseOrder[i];
    let status: StepStatus;
    if (currentIndex < 0) {
      status = 'pending';
    } else if (i < currentIndex) {
      status = 'done';
    } else if (i === currentIndex) {
      status = 'active';
    } else {
      status = 'pending';
    }
    steps.push({
      key,
      label: phaseLabel(key),
      icon: phaseIcon(key),
      status,
    });
  }
  return steps;
}

/** 从 GraphListener 事件流追加/更新步骤 */
export function applyToolEvent(steps: ExecutionStep[], event: {
  type: 'turn_start' | 'tool_executed' | 'turn_end';
  toolName?: string;
  durationMs?: number;
  success?: boolean;
  turn?: number;
  totalTurns?: number;
}): ExecutionStep[] {
  const next = [...steps];
  switch (event.type) {
    case 'turn_start': {
      const idx = next.findIndex(s => s.key === 'llm');
      if (idx >= 0) {
        next[idx] = {
          ...next[idx],
          status: 'active',
          detail: event.totalTurns
            ? `轮次 ${event.turn}/${event.totalTurns}`
            : `轮次 ${event.turn}`,
        };
      }
      break;
    }
    case 'tool_executed': {
      // 工具步骤在 llm 与 chain_contract 之间动态插入/更新
      const toolKey = `tool:${event.toolName}`;
      let idx = next.findIndex(s => s.key === toolKey);
      if (idx < 0) {
        const insertAt = next.findIndex(s => s.key === 'chain_contract');
        const newStep: ExecutionStep = {
          key: toolKey,
          label: event.toolName ?? '工具',
          icon: '🔧',
          status: 'done',
          durationMs: event.durationMs,
          detail: event.success === false ? '失败' : null,
        };
        if (insertAt >= 0) {
          next.splice(insertAt, 0, newStep);
        } else {
          next.push(newStep);
        }
      } else {
        next[idx] = {
          ...next[idx],
          status: event.success === false ? 'error' : 'done',
          durationMs: event.durationMs,
        };
      }
      break;
    }
    case 'turn_end': {
      const idx = next.findIndex(s => s.key === 'llm');
      if (idx >= 0) {
        next[idx] = { ...next[idx], status: 'done', detail: `${event.turn} 轮完成` };
      }
      break;
    }
  }
  return next;
}
