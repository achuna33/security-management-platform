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
  /** 悬浮说明：这一步在做什么、为什么需要（填补评估鸿沟） */
  description?: string | null;
}

export const PHASE_META: Record<string, { label: string; icon: string; description: string }> = {
  prepare: { label: '上下文组装', icon: '📦', description: '组装漏洞上下文：调用链代码、证据、语言槽位——这是模型看到的"案卷"' },
  workflow_sync: { label: 'Agent 就绪检查', icon: '🔌', description: '验证 Agent 运行时（模型/技能引擎/图服务）是否可用——不通则直接报错不进模型' },
  llm: { label: '模型推理', icon: '🧠', description: '大模型逐轮审读代码：判断污点是否贯通、是否存在漏洞——耗时最长的一步' },
  supplement: { label: '补码', icon: '📄', description: '模型点名请求更多方法代码（supplement_methods），系统从代码库取出追加到上下文' },
  tool_call: { label: '工具执行', icon: '🔧', description: 'Agent 调用工具：查调用图/跑 SAST 规则/展开断链前沿——工具结果实时返回给模型' },
  chain_contract: { label: '链契约校验', icon: '🔗', description: '校验模型是否处置了全部已知调用链（INV-4：链路只能多不能少）——漏链会触发追问修复' },
  edge_intake: { label: '边提议守门', icon: '🛡️', description: '模型提议的修边（断链修复）经证据复验（re-grep）后才入图——防止编造连接' },
  repair: { label: '契约修复', icon: '🔄', description: '链契约校验未通过时的追问修复轮——要求模型补齐遗漏的链处置' },
  saving: { label: '结果落库', icon: '💾', description: '审计结论+链级判定+边证据写入数据库，同时物化到 ∪ 调用图' },
  plan_gate: { label: 'INV-1 守门', icon: '🚪', description: '计划中 mandatory 单元全部处置才能关批——这是审计质量的底线检查' },
  publish: { label: '双写发布', icon: '📡', description: '审计结果双写到主平台（漏洞台账）+ 扫描编排——下游立即可见' },
  complete: { label: '完成', icon: '✅', description: '本缺陷审计完成——所有步骤已通过，结果已持久化' },
};

export function phaseLabel(key: string): string {
  return PHASE_META[key]?.label ?? key;
}

export function phaseIcon(key: string): string {
  return PHASE_META[key]?.icon ?? '⚙️';
}

export function phaseDescription(key: string): string {
  return PHASE_META[key]?.description ?? '';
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
      description: PHASE_META[key]?.description,
    });
  }
  return steps;
}

/** 后端审计 phase（HitDefectAuditOrchestrator reporter：workflow_sync/extracting/llm/supplement_round/sca_prompt/saving）→ 黑板相位 */
export function normalizeAuditPhase(phase?: string | null): string | null {
  switch (phase) {
    case 'workflow_sync':
      return 'workflow_sync';
    case 'extracting':
      return 'prepare';
    case 'llm':
    case 'supplement_round':
    case 'sca_prompt':
      return 'llm';
    case 'saving':
      return 'saving';
    default:
      return null;
  }
}

/**
 * 扫描任务大写 stage（ScanStage：QUEUED/PREPARE/PARSE_CALLGRAPH/SAST_SCAN/
 * AI_AUDIT/…/COMPLETED）→ AI 审计黑板相位。扫描流水线未到 AI 审计时返回 null
 * （黑板全 pending），进入 AI_AUDIT 后按审计相位推进。
 */
export function normalizeScanStage(stage?: string | null): string | null {
  const s = (stage ?? '').trim().toUpperCase();
  switch (s) {
    case 'PREPARE':
    case 'PARSE_CALLGRAPH':
      return 'prepare';
    case 'SAST_SCAN':
    case 'COMPONENT_SCAN':
      // 尚未进入 AI 审计——黑板保持待执行
      return null;
    case 'AI_AUDIT':
      return 'llm';
    case 'PERSIST':
      return 'saving';
    case 'COMPLETED':
      return 'complete';
    case 'FAILED':
    case 'TIMEOUT':
    case 'CANCELLED':
      return 'complete';
    default:
      // QUEUED/PENDING/INITIALIZING/RETRY_SCHEDULED 等
      return null;
  }
}

/** SSE/轮询增量事件（与后端 /execution/stream 事件形状对齐） */
export interface ExecutionStreamEvent {
  type: 'turn_start' | 'tool_executed' | 'turn_end' | 'phase' | 'done' | 'conversation';
  toolName?: string;
  durationMs?: number;
  success?: boolean;
  turn?: number;
  totalTurns?: number;
  phase?: string;
  promptTokens?: number;
  completionTokens?: number;
}

/** 从 GraphListener/SSE 事件流追加/更新步骤 */
export function applyToolEvent(steps: ExecutionStep[], event: ExecutionStreamEvent): ExecutionStep[] {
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
    case 'phase': {
      // 相位推进：之前 active 置 done，目标相位置 active
      const target = event.phase;
      if (!target) break;
      const idx = next.findIndex(s => s.key === target);
      if (idx >= 0) {
        for (let i = 0; i < next.length; i++) {
          if (next[i].status === 'active') {
            next[i] = { ...next[i], status: 'done' };
          }
        }
        next[idx] = { ...next[idx], status: 'active' };
      }
      break;
    }
    case 'done': {
      // 本轮 Agent 运行收束——llm 置 done
      const idx = next.findIndex(s => s.key === 'llm');
      if (idx >= 0 && next[idx].status === 'active') {
        next[idx] = { ...next[idx], status: 'done' };
      }
      break;
    }
  }
  return next;
}
