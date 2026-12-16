/**
 * 队列子组件共享的动作上下文：行、抽屉、批量条都从这里取「谁能做什么」，
 * 真正的请求在 pages/WorkQueue.tsx 与全局台账页的变更钩子里，子组件不直接调接口。
 *
 * 放在 .ts 文件里：组件文件只导出组件（快速刷新约束）。
 */
import { createContext, useContext } from 'react';
import type { ScopeRow } from '../../../hooks/useFindingScope';

export type ActionKind =
  /** 确认并指派：优先确认分组的主按钮（确认状态 + 可选负责人/截止） */
  | 'confirm_assign'
  /** 批量确认：批量条的「确认」与修复点组行的「批量确认」（可选负责人/截止） */
  | 'batch_confirm'
  /** 误报…（单条，或作用于修复点整组） */
  | 'false_positive'
  /** 批量误报…：必填理由 + 二次确认 + 可先抽 5 条核对 */
  | 'batch_false_positive'
  /** 指派…：不改状态 */
  | 'assign'
  /** 已忽略… */
  | 'ignore'
  /** 批量标为已忽略…：理由必填 + 二次确认（批量条通用组） */
  | 'batch_ignore'
  /** 风险接受…：到期日必填 */
  | 'risk_accept'
  /** 发起复测…：写流水后去发起扫描 */
  | 'retest'
  /** 批量发起复测…：备注可选 + 二次确认（通报后待跟进组） */
  | 'batch_retest'
  /** 通报到漏洞运营：项目级动作（待通报组主按钮与批量条） */
  | 'notify'
  /** 标记已修复（未经复测）…：降级入口，必填理由 + 二次确认 */
  | 'mark_fixed'
  /** 重开…：仅已修复 */
  | 'reopen'
  /** 撤销处置：已处置的行改回待处理 */
  | 'revert'
  /** 不认同 AI…：只记流水，不改状态 */
  | 'dissent_ai';

export type ActionRequest = { kind: ActionKind; rows: ScopeRow[] };

export type QueueActionContextValue = {
  /** 有没有 `vulnerability:update_status`：没有时全部处置入口不出现 */
  canDispose: boolean;
  /** 打开处置弹窗 */
  requestAction: (kind: ActionKind, rows: ScopeRow[]) => void;
  /** 打开轻详情抽屉 */
  openDrawer: (findingId: number) => void;
  /** 看证据：进漏洞审计工作台并定位 */
  openAudit: (row: ScopeRow) => void;
  /** 能否看证据（行有快照且集成方提供了入口） */
  canOpenAudit: (row: ScopeRow) => { ok: boolean; reason?: string };
  /** 发起 AI 审计（单条或批量） */
  startAiAudit: (rows: ScopeRow[]) => void;
  /** 正在 AI 审计的快照行 id */
  auditingIds: ReadonlySet<number>;
  /** 行内一键确认（乐观更新） */
  confirmRow: (row: ScopeRow) => void;
  confirmingIds: ReadonlySet<number>;
  /** 采纳 AI 建议 */
  acceptSuggestion: (row: ScopeRow) => void;
  /** 添加评论（同样需要处置权限）；projectId 按行所属项目给（跨项目页逐行不同） */
  addComment: (projectId: number | null | undefined, findingId: number, content: string) => Promise<{ ok: boolean; error?: string }>;
  /** 「为什么排在这」只在建议顺序下有意义 */
  showRankReason: boolean;
  /**
   * 去发起扫描：待复测组的主按钮（复测名单等着复测扫描）。null 表示当前页面没有
   * 「发起扫描」的去处（例如嵌在不能跳转的容器里），按钮按不可用渲染。
   */
  requestScan: (() => void) | null;
};

export const QueueActionContext = createContext<QueueActionContextValue | null>(null);

export const useQueueActionContext = (): QueueActionContextValue => {
  const value = useContext(QueueActionContext);
  if (!value) {
    throw new Error('QueueActionContext 未提供：工作队列的子组件只能在 WorkQueue 内使用');
  }
  return value;
};
