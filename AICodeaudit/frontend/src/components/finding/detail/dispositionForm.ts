import type { DispositionKind } from './dispositionModel';
import { FALSE_POSITIVE_INPUT_SOURCE_HINT, MANUAL_CLOSE_WARNING, RETEST_HINT } from './dispositionModel';

/**
 * 处置弹窗每种动作的表单配置（纯数据）。
 * snapshot = 未关联台账的快照行：只改状态，没有负责人、截止与到期。
 */

export type DispositionFieldConfig = {
  title: string;
  /** 结果说明（界面如实写结果状态） */
  resultText: string;
  remarkRequired: boolean;
  remarkLabel: string;
  remarkPlaceholder?: string;
  /** 误报：预设理由下拉 */
  reasonPreset: boolean;
  needAssignee: 'none' | 'optional' | 'required';
  needDueDate: boolean;
  needExpiry: 'none' | 'optional' | 'required';
  /** 固定显示的提示 */
  warning?: string;
  /** 需勾选的二次确认 */
  doubleConfirm?: string;
  okText: string;
};

const SNAPSHOT_NOTE = '该行未关联台账：只改快照行状态，备注随请求提交，但负责人、截止与到期无处记录。';

const LEADER_NOTE = '确认后处理状态变为「已确认」；负责人与截止日期可留空，稍后在「更多」里指派。';

export const dispositionFormConfig = (kind: DispositionKind, snapshot = false): DispositionFieldConfig => {
  const base: DispositionFieldConfig = {
    title: '',
    resultText: '',
    remarkRequired: false,
    remarkLabel: '备注（可选）',
    reasonPreset: false,
    needAssignee: 'none',
    needDueDate: false,
    needExpiry: 'none',
    okText: '确定',
  };
  const withSnapshot = (config: DispositionFieldConfig): DispositionFieldConfig =>
    snapshot
      ? {
          ...config,
          needAssignee: 'none',
          needDueDate: false,
          needExpiry: 'none',
          warning: [SNAPSHOT_NOTE, config.warning].filter(Boolean).join('\n'),
        }
      : config;

  switch (kind) {
    case 'confirm_assign':
      return withSnapshot({
        ...base,
        title: '确认并指派',
        resultText: snapshot ? '快照行状态 → 已确认' : '处理状态 → 已确认',
        needAssignee: 'optional',
        needDueDate: true,
        warning: snapshot ? undefined : LEADER_NOTE,
        okText: '确认',
      });
    case 'false_positive':
      return withSnapshot({
        ...base,
        // 与工作队列弹窗同动作同名（queue/DispositionModal 的 TITLES.false_positive）
        title: '标为误报',
        resultText: snapshot ? '快照行状态 → 误报' : '处理状态 → 误报',
        remarkRequired: true,
        remarkLabel: '理由',
        remarkPlaceholder: '写明可核对的依据，例如污点在哪一跳被净化、入口为何不可达',
        reasonPreset: true,
        warning: FALSE_POSITIVE_INPUT_SOURCE_HINT,
        okText: '标为误报',
      });
    case 'ignored':
      return {
        ...base,
        // 「标为已忽略」点出结果状态，与工作队列弹窗同名；不再只写「忽略」
        title: '标为已忽略',
        resultText: '处理状态 → 已忽略',
        needExpiry: 'optional',
        warning: '「已忽略」适用于低优先或暂不处理；到期后可重新进入待处理。',
        okText: '标为已忽略',
      };
    case 'risk_accept':
      return {
        ...base,
        title: '风险接受',
        resultText: '处理状态 → 风险接受',
        remarkRequired: true,
        remarkLabel: '理由或审批单号',
        remarkPlaceholder: '写明接受该风险的理由，或对应的审批单号',
        needExpiry: 'required',
        okText: '接受风险',
      };
    case 'assign':
      return {
        ...base,
        title: '指派',
        resultText: '不改处理状态',
        needAssignee: 'required',
        needDueDate: true,
        okText: '指派',
      };
    case 'retest':
      return {
        ...base,
        title: '发起复测',
        resultText: '只记流水，不改处理状态',
        remarkLabel: '说明（可选）',
        warning: RETEST_HINT,
        okText: '去发起扫描',
      };
    case 'confirm_fixed':
      return withSnapshot({
        ...base,
        title: '确认已修复',
        resultText: snapshot ? '快照行状态 → 已修复' : '处理状态 → 已修复（代码修复）',
        remarkLabel: '确认依据（可选）',
        remarkPlaceholder: '扫描已提示疑似已修复；证据较弱时建议写明你核对了什么',
        okText: '确认已修复',
      });
    case 'still_present':
      return withSnapshot({
        ...base,
        title: '仍在',
        resultText: snapshot ? '快照行状态 → 待处理' : '处理状态 → 待处理',
        remarkRequired: true,
        remarkLabel: '理由',
        remarkPlaceholder: '写明漏洞仍然存在的依据',
        okText: '确认仍在',
      });
    case 'accept_suggestion':
      return { ...base, title: '采纳 AI 建议', resultText: '处理状态 → AI 建议的状态', okText: '采纳' };
    case 'ai_dissent':
      return {
        ...base,
        title: '不认同 AI 结论',
        resultText: '只记流水，不改处理状态，也不改 AI 结论',
        remarkRequired: true,
        remarkLabel: '理由',
        remarkPlaceholder: '写明你不认同 AI 结论的依据，便于复核',
        okText: '提交',
      };
    case 'manual_close':
      return withSnapshot({
        ...base,
        title: '标记已修复（未经复测）',
        resultText: snapshot
          ? '快照行状态 → 已修复，并带「未经复测」标记'
          : '处理状态 → 已修复，并带「未经复测」标记',
        remarkRequired: true,
        remarkLabel: '理由',
        remarkPlaceholder: '写明关闭依据',
        warning: MANUAL_CLOSE_WARNING,
        doubleConfirm: '我已知悉：这是未经扫描验证的关闭',
        okText: '标记已修复',
      });
    case 'reopen':
      return withSnapshot({
        ...base,
        title: '重开',
        resultText: snapshot ? '快照行状态 → 待处理' : '处理状态 → 待处理',
        remarkRequired: true,
        remarkLabel: '理由',
        remarkPlaceholder: '写明重开的依据',
        okText: '重开',
      });
    default:
      return base;
  }
};

/** 误报理由的拦截提示（理由文本拿「未发现输入源」当关闭依据时）。 */
export const INPUT_SOURCE_CLOSURE_ERROR =
  '「未发现输入源」不能作为误报理由：静态分析未识别到输入源，不等于不可达。请改用「已忽略」或补充依据。';
