/**
 * 组件漏洞「来源」（ComponentVulnerability.dataSource）→ 用户可读文案。
 * 后端取值（ComponentPersistenceService / ComponentRiskServiceImpl）：
 * local=本地漏洞库命中；online=在线 OSV 命中（detailsUrl 指向 osv.dev）；hybrid=本地库 + 在线 OSV 补齐。
 * 空值显示 —；未收录的新取值不把原始枚举当正文——正文固定「其他来源」，原文只放进悬浮提示。
 * 与组件风险页（ComponentRisk.tsx dataSourceLabel）同一套词表。
 */

export const COMPONENT_DATA_SOURCE_LABEL: Record<string, string> = {
  local: '本地漏洞库',
  online: '在线 OSV',
  hybrid: '本地未命中 + 在线 OSV',
};

export type ComponentDataSourceLabel = {
  /** 单元格正文（已知值 = 中文文案；未知非空值 = 其他来源；空值 = —） */
  text: string;
  /** 悬浮提示：仅未知非空值携带原始取值，供排查 */
  tooltip?: string;
};

function labelOf(table: Record<string, string>, src?: string | null): ComponentDataSourceLabel {
  const raw = (src ?? '').trim();
  if (!raw) {
    return { text: '—' };
  }
  const known = table[raw.toLowerCase()];
  if (known) {
    return { text: known };
  }
  return { text: '其他来源', tooltip: raw };
}

/** 组件漏洞来源 → 展示文案（大小写不敏感） */
export function componentDataSourceLabel(src?: string | null): ComponentDataSourceLabel {
  return labelOf(COMPONENT_DATA_SOURCE_LABEL, src);
}

/**
 * 组件清单「来源」（ProjectComponent.resolutionSource，版本是从哪儿定下来的）→ 用户可读文案。
 * 后端取值：manifest=清单声明（pom / package.json / composer.json…）；
 * lock、node-worker-lockfile=锁文件；installed=已安装；runtime-lib=运行时依赖；
 * sbom=SBOM；bom=版本由 BOM 补全；chat-hook=对话里导入的扫描结果。
 * 空值与未收录取值的处理与漏洞来源一致。
 */
export const COMPONENT_RESOLUTION_SOURCE_LABEL: Record<string, string> = {
  manifest: '清单声明',
  lock: '锁文件',
  'node-worker-lockfile': '锁文件',
  installed: '已安装',
  'runtime-lib': '运行时依赖',
  sbom: 'SBOM',
  bom: 'BOM 补全',
  'chat-hook': '对话导入',
};

/** 组件版本来源 → 展示文案（大小写不敏感） */
export function componentResolutionSourceLabel(src?: string | null): ComponentDataSourceLabel {
  return labelOf(COMPONENT_RESOLUTION_SOURCE_LABEL, src);
}
