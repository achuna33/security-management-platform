/**
 * S6+/TODO-074 增强：执行步骤类型与组装——Agent 执行管线的步骤化模型。
 * 与后端 GraphListener/审计阶段上报同构：每个步骤有 status/label/detail/duration。
 */
import { toolNameLabel } from './toolNameLabels';

export type StepStatus = 'pending' | 'active' | 'done' | 'error' | 'skipped';

export interface ExecutionStep {
  key: string;
  /** 用户可读的步骤名：工具步骤经 toolNameLabel 翻译，相位步骤取 PHASE_META.label */
  label: string;
  status: StepStatus;
  /** 时延 ms（done 后填入） */
  durationMs?: number | null;
  /** 补充信息（token 数/工具名/错误码等） */
  detail?: string | null;
  /** 图标 key（emoji 已下线），渲染时经 executionStepIcon 换成 antd 图标 */
  icon?: string;
  /**
   * true = label 没有中文映射、是内部名原样显示（后端新增的工具/相位），
   * 渲染方降为次要颜色；不吞掉未知步骤，便于排查。
   */
  unmappedLabel?: boolean;
  /** 悬浮说明：这一步在做什么、为什么需要（填补评估鸿沟） */
  description?: string | null;
}

/**
 * 相位元数据。label/description 面向使用者：不出现内部代号（INV-x）、工具内部名
 * （supplement_methods / re-grep）与「黑板 / 修边 / ∪ 图」等内部叫法。
 */
export const PHASE_META: Record<string, { label: string; icon: string; description: string }> = {
  prepare: { label: '上下文组装', icon: 'context', description: '组装漏洞上下文：调用链代码、证据与项目语言信息——这是模型看到的"案卷"' },
  workflow_sync: { label: 'Agent 就绪检查', icon: 'runtime', description: '检查 Agent 运行环境（模型、技能引擎、调用图服务）是否可用——不可用则直接报错，不进入模型' },
  llm: { label: '模型推理', icon: 'llm', description: '大模型逐轮审读代码：判断污点是否贯通、是否存在漏洞——耗时最长的一步' },
  supplement: { label: '补充方法体', icon: 'supplement', description: '模型点名请求更多方法代码，系统从代码库取出追加到上下文' },
  tool_call: { label: '工具执行', icon: 'tool', description: 'Agent 调用工具：查询调用图、运行检测规则、扩展调用边界——工具结果实时返回给模型' },
  chain_contract: { label: '调用链完整性校验', icon: 'contract', description: '校验模型是否处置了全部已知调用链（调用链只增不减）——漏链会触发追问修复' },
  edge_intake: { label: '调用关系复核', icon: 'guard', description: '模型提议的调用关系（用于接上断开的调用链）经证据复核后才并入调用图——防止编造连接' },
  repair: { label: '补齐处置', icon: 'repair', description: '调用链完整性校验未通过时的追问修复轮——要求模型补齐遗漏的链处置' },
  saving: { label: '保存结果', icon: 'saving', description: '审计结论、链级判定与调用关系证据写入数据库，同时并入调用图' },
  plan_gate: { label: '必检项核对', icon: 'gate', description: '计划中的必检单元全部处置才能结束本批审计——这是审计质量的底线检查' },
  publish: { label: '同步结果', icon: 'publish', description: '审计结果同步到主平台（漏洞台账）与扫描编排——下游立即可见' },
  complete: { label: '完成', icon: 'complete', description: '本条漏洞审计完成——所有步骤已通过，结果已持久化' },
};

/** 相位标签表（步骤 key → 用户可读步骤名），供 stepKeyLabel 等按 key 查询 */
export const PHASE_LABELS: Record<string, string> = Object.fromEntries(
  Object.entries(PHASE_META).map(([key, meta]) => [key, meta.label]),
);

export function phaseLabel(key: string): string {
  return PHASE_META[key]?.label ?? key;
}

/** 步骤图标 key；未知相位回退通用步骤图标 */
export function phaseIcon(key: string): string {
  return PHASE_META[key]?.icon ?? 'step';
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
        // 工具内部名翻成中文；没映射的原样显示并标记，渲染时降为次要颜色
        const toolDisplay = toolNameLabel(event.toolName);
        const newStep: ExecutionStep = {
          key: toolKey,
          label: toolDisplay.label,
          unmappedLabel: !toolDisplay.mapped,
          icon: 'tool',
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
