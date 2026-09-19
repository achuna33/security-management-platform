/** 漏洞列表「字段设置」相关常量与默认值 */

export const VULN_LIST_COLUMNS_PREF_KEY = 'vulnerability_list_columns';

export interface VulnListColumnMeta {
  key: string;
  title: string;
  /** 必选列不可关闭 */
  required?: boolean;
  /** 默认是否显示；未配置时视为 true */
  defaultVisible?: boolean;
}

/**
 * 可配置列（不含操作列的渲染逻辑，仅元数据）。
 * action / vulnNo / name 为必选。
 */
export const VULN_LIST_COLUMN_METAS: VulnListColumnMeta[] = [
  { key: 'vulnNo', title: '漏洞编号', required: true },
  { key: 'name', title: '漏洞名称', required: true },
  { key: 'systemName', title: '所属系统' },
  { key: 'teamName', title: '业务线' },
  { key: 'assetIp', title: '资产 IP' },
  { key: 'assetPort', title: '端口' },
  { key: 'assetType', title: '资产类型' },
  { key: 'subsystemName', title: '子系统名称' },
  { key: 'type', title: '漏洞类型' },
  { key: 'severity', title: '危害等级' },
  { key: 'cveId', title: 'CVE' },
  { key: 'slaProgress', title: 'SLA / 进度' },
  { key: 'status', title: '跟踪状态' },
  { key: 'assignee', title: '当前处理人' },
  { key: 'discoveryDate', title: '发现时间' },
  { key: 'discoveryType', title: '发现类型' },
  { key: 'tags', title: '标签' },
  { key: 'fixDate', title: '修复时间' },
  { key: 'discoveredBy', title: '发现人' },
  { key: 'systemOwner', title: '系统负责人' },
  { key: 'remarks', title: '备注' },
  { key: 'action', title: '操作', required: true },
];

export const getDefaultVisibleVulnListColumns = (): string[] =>
  VULN_LIST_COLUMN_METAS
    .filter((col) => col.defaultVisible !== false)
    .map((col) => col.key);

export const normalizeVisibleVulnListColumns = (keys: unknown): string[] => {
  const defaults = getDefaultVisibleVulnListColumns();
  if (!Array.isArray(keys)) {
    return defaults;
  }
  const allowed = new Set(VULN_LIST_COLUMN_METAS.map((c) => c.key));
  const required = VULN_LIST_COLUMN_METAS.filter((c) => c.required).map((c) => c.key);
  const selected = keys
    .map((k) => String(k))
    .filter((k) => allowed.has(k));
  const merged = new Set([...selected, ...required]);
  // 保持与元数据定义一致的顺序
  return VULN_LIST_COLUMN_METAS.map((c) => c.key).filter((k) => merged.has(k));
};

export const parseVulnListColumnsPreference = (raw: unknown): string[] => {
  if (raw == null || raw === '') {
    return getDefaultVisibleVulnListColumns();
  }
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch {
      return getDefaultVisibleVulnListColumns();
    }
  }
  if (Array.isArray(parsed)) {
    return normalizeVisibleVulnListColumns(parsed);
  }
  if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { visibleKeys?: unknown }).visibleKeys)) {
    return normalizeVisibleVulnListColumns((parsed as { visibleKeys: unknown[] }).visibleKeys);
  }
  return getDefaultVisibleVulnListColumns();
};
