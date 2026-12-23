/**
 * Agent 工具 / 执行步骤内部名 → 用户可读中文名。
 *
 * 执行过程里的工具步骤按 `tool:<工具名>` 上报（supplement_methods、expand_frontier…），
 * 此前页面直接把工具名原样显示给用户。这里集中维护映射；后端新增工具时在
 * TOOL_NAME_LABELS 补一行即可。
 *
 * 映射不全时不吞掉：原样返回（mapped=false），由渲染方降为次要颜色。
 */

/** Agent 工具名 → 中文名（与后端 AgentTool.name() 对齐） */
export const TOOL_NAME_LABELS: Record<string, string> = {
  supplement_methods: '补充方法体',
  expand_frontier: '扩展调用边界',
  query_callers: '查询调用方',
  query_callees: '查询被调用方',
  verify_no_callers: '复核调用方',
  run_sast_rules: '运行检测规则',
  're-grep': '复核证据',
  read_source_file: '读取源码文件',
  grep_source: '检索源码',
  discover_source: '查找源码位置',
  search_security_config: '检索安全配置',
  search_vuln_intel: '检索漏洞情报',
  rag_search: '检索项目知识库',
  list_findings: '列出发现',
  get_project_context: '获取项目上下文',
  get_current_model: '查看当前模型',
};

export interface InternalNameDisplay {
  /** 展示文案：已映射为中文名，或未映射时原样的内部名 */
  label: string;
  /** false = 没有中文映射，渲染方应降为次要颜色 */
  mapped: boolean;
}

/** 去掉平台侧可能带上的 `tool:` 前缀与首尾空白，统一小写比较 */
const normalizeToolName = (name: string): string => name.trim().replace(/^tool:/i, '').toLowerCase();

export function toolNameLabel(name?: string | null): InternalNameDisplay {
  const raw = (name ?? '').trim();
  if (!raw) {
    return { label: '工具', mapped: false };
  }
  const label = TOOL_NAME_LABELS[normalizeToolName(raw)];
  return label ? { label, mapped: true } : { label: raw, mapped: false };
}

/** 步骤 key 是否为工具步骤（`tool:<工具名>`） */
export function isToolStepKey(key?: string | null): boolean {
  return /^tool:/i.test((key ?? '').trim());
}

/** 从 `tool:<工具名>` 取工具名；非工具步骤返回 null */
export function toolNameFromStepKey(key?: string | null): string | null {
  const raw = (key ?? '').trim();
  return isToolStepKey(raw) ? raw.replace(/^tool:/i, '') : null;
}

/**
 * 执行步骤 key → 展示文案。工具步骤走工具名映射，其余步骤查调用方传入的
 * 相位标签表（如 PHASE_META 的 label）；两边都没有时原样返回并标记未映射。
 */
export function stepKeyLabel(
  key?: string | null,
  phaseLabels: Record<string, string | undefined> = {},
): InternalNameDisplay {
  const raw = (key ?? '').trim();
  const tool = toolNameFromStepKey(raw);
  if (tool != null) {
    return toolNameLabel(tool);
  }
  const phase = raw ? phaseLabels[raw] : undefined;
  return phase ? { label: phase, mapped: true } : { label: raw || '步骤', mapped: false };
}
