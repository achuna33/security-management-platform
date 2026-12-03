/** 标签基元用的词表与小工具（非组件，单独成文件以便快速刷新）。 */

/** 可达性（输入源标记）的简短文案：未知就是未知，不写成「否」。 */
export const REACH_LABELS: Record<string, string> = {
  WEB: '外部可达',
  OTHER_SOURCE: '有输入源',
  UNKNOWN: '可达性未知',
  NOT_APPLICABLE: '不适用',
};

export const reachLabel = (mark?: string | null): string =>
  REACH_LABELS[(mark || 'UNKNOWN').toUpperCase()] ?? REACH_LABELS.UNKNOWN;

/** 修复方式的用户语言。 */
export const RESOLUTION_LABELS: Record<string, string> = {
  code_fixed: '代码修复',
  control_added: '补充控制',
  upstream_covered: '上游已覆盖',
  risk_accepted: '风险接受',
  manual_closed: '人工关闭（未经复测）',
  pending_code_fixed: '待验证修复',
  engine_switch: '引擎切换',
};

export const resolutionLabel = (resolution?: string | null): string | null =>
  resolution ? RESOLUTION_LABELS[resolution] ?? resolution : null;

/** 通报状态：说用户关心的结果（是否已通报），不说实现（同步）。 */
export const SYNC_LABELS: Record<string, string> = {
  synced: '已通报',
  partial: '部分通报',
  failed: '通报失败',
  pending: '待通报',
};

export const syncStatusLabel = (status?: string | null): string =>
  SYNC_LABELS[(status || '').toLowerCase()] ?? '未通报';

/** 路径数的用户语言：走通几条、共几条；单路径不显示。 */
export const pathSummary = (total?: number | null, completed?: number | null): string | null => {
  if (!total || total <= 1) return null;
  const done = completed ?? 0;
  return done >= total ? `${total} 条路径全走通` : `${done}/${total} 条路径走通`;
};

/** 台账行的落点：位置快照优先，其次标题里的「类名:行号」，最后如实写「位置未记录」。 */
export const findingLocation = (row: {
  lastSeenFile?: string | null;
  lastSeenLine?: string | null;
  lastSeenMethod?: string | null;
  title?: string | null;
  kind?: string | null;
  vulnType?: string | null;
}): { text: string; exact: boolean } => {
  if (row.lastSeenFile) {
    const line = row.lastSeenLine ? `:L${row.lastSeenLine}` : '';
    return { text: `${row.lastSeenFile}${line}${row.lastSeenMethod ? ` · ${row.lastSeenMethod}` : ''}`, exact: true };
  }
  const title = (row.title || '').trim();
  const match = title.match(/^(.+?):L(\d+)/);
  if (match) {
    return { text: `${match[1]}:L${match[2]}`, exact: false };
  }
  if ((row.kind || '').toLowerCase() === 'llm' || (row.vulnType || '').toLowerCase().includes('patrol')) {
    return { text: '入口巡检发现', exact: false };
  }
  return { text: '位置未记录', exact: false };
};
