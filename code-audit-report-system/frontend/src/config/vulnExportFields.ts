/** 漏洞 CSV 导出「字段配置」相关常量与默认值 */

export const VULN_EXPORT_COLUMNS_PREF_KEY = 'vulnerability_export_columns';

export interface VulnExportFieldMeta {
  key: string;
  title: string;
  /** 必选字段不可关闭 */
  required?: boolean;
  /** 默认是否勾选；未配置时视为 true */
  defaultSelected?: boolean;
}

/**
 * 可导出字段（与后端 /vulnerabilities/export 的 fields 参数对齐）。
 * vulnNo / name 为必选。
 */
export const VULN_EXPORT_FIELD_METAS: VulnExportFieldMeta[] = [
  { key: 'vulnNo', title: '漏洞编号', required: true },
  { key: 'name', title: '漏洞名称', required: true },
  { key: 'systemName', title: '系统名称' },
  { key: 'teamName', title: '所属业务线' },
  { key: 'assetIp', title: '资产IP' },
  { key: 'assetPort', title: '端口' },
  { key: 'assetType', title: '资产类型' },
  { key: 'subsystemName', title: '子系统名称' },
  { key: 'systemVersion', title: '系统版本' },
  { key: 'type', title: '漏洞类型' },
  { key: 'severity', title: '危害等级' },
  { key: 'discoveryType', title: '发现类型' },
  { key: 'discoveryDate', title: '发现时间' },
  { key: 'tags', title: '标签' },
  { key: 'description', title: '问题描述' },
  { key: 'vulContent', title: '测试过程' },
  { key: 'fixSuggestion', title: '修复建议' },
  { key: 'status', title: '跟踪状态' },
  { key: 'dueDate', title: 'SLA截止' },
  { key: 'systemOwner', title: '系统负责人' },
  { key: 'cveId', title: 'CVE编号' },
  { key: 'cweId', title: 'CWE编号' },
  { key: 'cvssScore', title: 'CVSS分数' },
  { key: 'externalTicketId', title: '外部工单号' },
  { key: 'sourceScanner', title: '扫描器来源' },
  { key: 'ignoreReason', title: '忽略原因' },
  { key: 'fixDate', title: '修复时间', defaultSelected: false },
  { key: 'remarks', title: '备注', defaultSelected: false },
];

export const getDefaultExportVulnFields = (): string[] =>
  VULN_EXPORT_FIELD_METAS
    .filter((field) => field.defaultSelected !== false)
    .map((field) => field.key);

export const normalizeExportVulnFields = (keys: unknown): string[] => {
  const defaults = getDefaultExportVulnFields();
  if (!Array.isArray(keys)) {
    return defaults;
  }
  const allowed = new Set(VULN_EXPORT_FIELD_METAS.map((f) => f.key));
  const required = VULN_EXPORT_FIELD_METAS.filter((f) => f.required).map((f) => f.key);
  const aliasMap: Record<string, string> = {
    vulnContent: 'vulContent',
    vul_content: 'vulContent',
  };
  const selected = keys
    .map((k) => {
      const raw = String(k);
      return aliasMap[raw] || raw;
    })
    .filter((k) => allowed.has(k));
  const merged = new Set([...selected, ...required]);
  return VULN_EXPORT_FIELD_METAS.map((f) => f.key).filter((k) => merged.has(k));
};

export const parseVulnExportFieldsPreference = (raw: unknown): string[] => {
  if (raw == null || raw === '') {
    return getDefaultExportVulnFields();
  }
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch {
      return getDefaultExportVulnFields();
    }
  }
  if (Array.isArray(parsed)) {
    return normalizeExportVulnFields(parsed);
  }
  if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { visibleKeys?: unknown }).visibleKeys)) {
    return normalizeExportVulnFields((parsed as { visibleKeys: unknown[] }).visibleKeys);
  }
  return getDefaultExportVulnFields();
};
